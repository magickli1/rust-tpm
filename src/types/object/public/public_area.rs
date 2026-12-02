//! Object public area (`TPMT_PUBLIC` / `TPM2B_PUBLIC`) and public parameters.

use crate::types::algorithm::ecc::EccPoint;
use crate::types::algorithm::rsa::PublicKeyRsa;
use crate::types::algorithm::schemes::{AsymmetricScheme, KdfScheme, KeyedHashScheme};
use crate::types::algorithm::symmetric::SymmetricDefinition;
use crate::types::attributes::{
    ObjectAttributes, TPMA_OBJECT_SIGN_DEFAULT, TPMA_OBJECT_STORAGE_DEFAULT,
};
use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::interface_types::{AlgorithmId, EccCurve, HashingAlgorithm};
use crate::types::marshal::{decode_sized, encode_sized, impl_marshal, Decode, Encode, Reader};
use crate::types::structures::digest::Digest;
use crate::types::structures::names::Name;

/// Algorithm-specific public parameters (`TPMU_PUBLIC_PARMS`).
#[doc(alias = "TPMU_PUBLIC_PARMS")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicParameters {
    /// RSA key.
    Rsa {
        /// Symmetric algorithm for restricted decryption keys.
        symmetric: SymmetricDefinition,
        /// Signing / encryption scheme.
        scheme: AsymmetricScheme,
        /// Modulus size in bits.
        key_bits: u16,
        /// Public exponent (`0` = 65537).
        exponent: u32,
    },
    /// ECC key.
    Ecc {
        /// Symmetric algorithm for restricted decryption keys.
        symmetric: SymmetricDefinition,
        /// Signing / key-exchange scheme.
        scheme: AsymmetricScheme,
        /// Curve.
        curve: EccCurve,
        /// KDF scheme.
        kdf: KdfScheme,
    },
    /// Keyed-hash object (HMAC key or sealed data).
    KeyedHash(KeyedHashScheme),
    /// Symmetric cipher key.
    SymCipher(SymmetricDefinition),
}

impl PublicParameters {
    /// TPM algorithm id for this parameters object (`TPM_ALG_*`).
    pub fn object_type(&self) -> u16 {
        match self {
            Self::Rsa { .. } => TPM_ALG_RSA,
            Self::Ecc { .. } => TPM_ALG_ECC,
            Self::KeyedHash(_) => TPM_ALG_KEYEDHASH,
            Self::SymCipher(_) => TPM_ALG_SYMCIPHER,
        }
    }

    fn default_unique(&self) -> PublicUnique {
        match self {
            Self::Rsa { .. } => PublicUnique::Rsa(PublicKeyRsa::default()),
            Self::Ecc { .. } => PublicUnique::Ecc(EccPoint::default()),
            Self::KeyedHash(_) | Self::SymCipher(_) => PublicUnique::Digest(Digest::default()),
        }
    }
}

impl Encode for PublicParameters {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Rsa {
                symmetric,
                scheme,
                key_bits,
                exponent,
            } => {
                symmetric.encode(out);
                scheme.encode(out);
                key_bits.encode(out);
                exponent.encode(out);
            }
            Self::Ecc {
                symmetric,
                scheme,
                curve,
                kdf,
            } => {
                symmetric.encode(out);
                scheme.encode(out);
                curve.encode(out);
                kdf.encode(out);
            }
            Self::KeyedHash(s) => s.encode(out),
            Self::SymCipher(s) => s.encode(out),
        }
    }
}

/// Unique identifier / public key (`TPMU_PUBLIC_ID`).
#[doc(alias = "TPMU_PUBLIC_ID")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicUnique {
    /// Keyed-hash or symmetric-cipher unique digest.
    Digest(Digest),
    /// RSA modulus.
    Rsa(PublicKeyRsa),
    /// ECC public point.
    Ecc(EccPoint),
}

impl Encode for PublicUnique {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Digest(d) => d.encode(out),
            Self::Rsa(n) => n.encode(out),
            Self::Ecc(p) => p.encode(out),
        }
    }
}

/// Object public area (`TPMT_PUBLIC`; `TPM2B_PUBLIC` when sized).
///
/// Keeps the exact wire bytes so [`Public::name`] is byte-exact for areas
/// returned by the TPM.
#[doc(alias = "TPMT_PUBLIC")]
#[doc(alias = "TPM2B_PUBLIC")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    raw: Vec<u8>,
    name_alg: HashingAlgorithm,
    attributes: ObjectAttributes,
    auth_policy: Digest,
    parameters: PublicParameters,
    unique: PublicUnique,
}

impl Public {
    /// Object type (`TPMI_ALG_PUBLIC`).
    pub fn object_type(&self) -> AlgorithmId {
        AlgorithmId::new(self.parameters.object_type())
    }
    /// Name algorithm.
    pub fn name_alg(&self) -> HashingAlgorithm {
        self.name_alg
    }
    /// Object attributes.
    pub fn object_attributes(&self) -> ObjectAttributes {
        self.attributes
    }
    /// Policy digest.
    pub fn auth_policy(&self) -> &Digest {
        &self.auth_policy
    }
    /// Algorithm parameters.
    pub fn parameters(&self) -> &PublicParameters {
        &self.parameters
    }
    /// Unique field / public key.
    pub fn unique(&self) -> &PublicUnique {
        &self.unique
    }

    /// Object Name: `nameAlg ‖ H_nameAlg(TPMT_PUBLIC)`.
    pub fn name(&self) -> Result<Name> {
        let mut v = self.name_alg.id().to_be_bytes().to_vec();
        v.extend_from_slice(&crate::types::marshal::digest(self.name_alg, &[&self.raw])?);
        Name::try_from(v)
    }

    /// `TPM2B_PUBLIC` bytes (size prefix + `TPMT_PUBLIC`).
    pub fn to_tpm2b_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.raw.len() + 2);
        encode_sized(self, &mut out);
        out
    }

    /// Parse `TPM2B_PUBLIC` bytes (exact length).
    pub fn from_tpm2b_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let p = decode_sized(&mut r)?;
        r.finish()?;
        Ok(p)
    }
}

impl Encode for Public {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.raw);
    }
}

impl Decode for Public {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let start = r.position();
        let ty = r.u16()?;
        let name_alg = HashingAlgorithm::decode(r)?;
        let attributes = ObjectAttributes::from_bits(r.u32()?);
        let auth_policy = Digest::decode(r)?;
        let (parameters, unique) = match ty {
            TPM_ALG_RSA => {
                let p = PublicParameters::Rsa {
                    symmetric: SymmetricDefinition::decode(r)?,
                    scheme: AsymmetricScheme::decode(r)?,
                    key_bits: r.u16()?,
                    exponent: r.u32()?,
                };
                (p, PublicUnique::Rsa(PublicKeyRsa::decode(r)?))
            }
            TPM_ALG_ECC => {
                let p = PublicParameters::Ecc {
                    symmetric: SymmetricDefinition::decode(r)?,
                    scheme: AsymmetricScheme::decode(r)?,
                    curve: EccCurve::decode(r)?,
                    kdf: KdfScheme::decode(r)?,
                };
                (p, PublicUnique::Ecc(EccPoint::decode(r)?))
            }
            TPM_ALG_KEYEDHASH => (
                PublicParameters::KeyedHash(KeyedHashScheme::decode(r)?),
                PublicUnique::Digest(Digest::decode(r)?),
            ),
            TPM_ALG_SYMCIPHER => (
                PublicParameters::SymCipher(SymmetricDefinition::decode(r)?),
                PublicUnique::Digest(Digest::decode(r)?),
            ),
            _ => return Err(Error::invalid("unknown public object type")),
        };
        Ok(Self {
            raw: r.since(start).to_vec(),
            name_alg,
            attributes,
            auth_policy,
            parameters,
            unique,
        })
    }
}

impl_marshal!(Public);

/// Builder for [`Public`].
#[derive(Debug, Clone)]
pub struct PublicBuilder {
    name_alg: HashingAlgorithm,
    attributes: ObjectAttributes,
    auth_policy: Digest,
    parameters: PublicParameters,
    unique: Option<PublicUnique>,
}

impl PublicBuilder {
    /// Start from algorithm parameters; nameAlg defaults to SHA-256.
    pub fn new(parameters: PublicParameters) -> Self {
        Self {
            name_alg: HashingAlgorithm::Sha256,
            attributes: ObjectAttributes::default(),
            auth_policy: Digest::default(),
            parameters,
            unique: None,
        }
    }
    /// Set the name algorithm.
    pub fn with_name_alg(mut self, alg: HashingAlgorithm) -> Self {
        self.name_alg = alg;
        self
    }
    /// Set object attributes.
    pub fn with_object_attributes(mut self, attributes: ObjectAttributes) -> Self {
        self.attributes = attributes;
        self
    }
    /// Set the policy digest.
    pub fn with_auth_policy(mut self, policy: Digest) -> Self {
        self.auth_policy = policy;
        self
    }
    /// Set the unique field (default: empty of the matching kind).
    pub fn with_unique(mut self, unique: PublicUnique) -> Self {
        self.unique = Some(unique);
        self
    }

    /// Validate and marshal.
    pub fn build(self) -> Result<Public> {
        let unique = self
            .unique
            .unwrap_or_else(|| self.parameters.default_unique());
        let kinds_match = matches!(
            (&self.parameters, &unique),
            (PublicParameters::Rsa { .. }, PublicUnique::Rsa(_))
                | (PublicParameters::Ecc { .. }, PublicUnique::Ecc(_))
                | (PublicParameters::KeyedHash(_), PublicUnique::Digest(_))
                | (PublicParameters::SymCipher(_), PublicUnique::Digest(_))
        );
        if !kinds_match {
            return Err(Error::invalid("public unique does not match object type"));
        }
        if self.name_alg == HashingAlgorithm::Null {
            return Err(Error::invalid("public nameAlg must not be NULL"));
        }
        let mut raw = Vec::new();
        self.parameters.object_type().encode(&mut raw);
        self.name_alg.encode(&mut raw);
        self.attributes.bits().encode(&mut raw);
        self.auth_policy.encode(&mut raw);
        self.parameters.encode(&mut raw);
        unique.encode(&mut raw);
        Ok(Public {
            raw,
            name_alg: self.name_alg,
            attributes: self.attributes,
            auth_policy: self.auth_policy,
            parameters: self.parameters,
            unique,
        })
    }

    /// Unrestricted ECDSA/SHA-256 signing key on `curve` (`tpm2_create -G ecc` style).
    pub fn ecc_signing(curve: EccCurve) -> Result<Public> {
        Self::ecc_sign(curve, ObjectAttributes::from_bits(TPMA_OBJECT_SIGN_DEFAULT))
    }

    fn ecc_sign(curve: EccCurve, attributes: ObjectAttributes) -> Result<Public> {
        Self::new(PublicParameters::Ecc {
            symmetric: SymmetricDefinition::Null,
            scheme: AsymmetricScheme::EcDsa(HashingAlgorithm::Sha256),
            curve,
            kdf: KdfScheme::Null,
        })
        .with_object_attributes(attributes)
        .build()
    }

    fn ecc_decrypt(curve: EccCurve, attributes: ObjectAttributes) -> Result<Public> {
        Self::new(PublicParameters::Ecc {
            symmetric: SymmetricDefinition::AES_128_CFB,
            scheme: AsymmetricScheme::Null,
            curve,
            kdf: KdfScheme::Null,
        })
        .with_object_attributes(attributes)
        .build()
    }

    /// Restricted ECC storage (parent) key with AES-128-CFB.
    pub fn ecc_storage(curve: EccCurve) -> Result<Public> {
        Self::ecc_decrypt(
            curve,
            ObjectAttributes::from_bits(TPMA_OBJECT_STORAGE_DEFAULT),
        )
    }

    /// Restricted RSA storage (parent) key with AES-128-CFB.
    pub fn rsa_storage(key_bits: u16) -> Result<Public> {
        Self::new(PublicParameters::Rsa {
            symmetric: SymmetricDefinition::AES_128_CFB,
            scheme: AsymmetricScheme::Null,
            key_bits,
            exponent: 0,
        })
        .with_object_attributes(ObjectAttributes::from_bits(TPMA_OBJECT_STORAGE_DEFAULT))
        .build()
    }

    /// Sealed data object. Empty `auth_policy`: password (userWithAuth);
    /// otherwise policy-only (adminWithPolicy, no userWithAuth).
    pub fn sealed_data(auth_policy: Digest) -> Result<Public> {
        let base =
            ObjectAttributes::FIXED_TPM | ObjectAttributes::FIXED_PARENT | ObjectAttributes::NO_DA;
        // Caller supplies `inSensitive.data`, so `sensitiveDataOrigin` stays clear.
        // Policy seals use `adminWithPolicy` (bit 7). Bit 22 is reserved and the TPM
        // rejects it with TPM_RC_ATTRIBUTES.
        let attributes = if auth_policy.is_empty() {
            base | ObjectAttributes::USER_WITH_AUTH
        } else {
            base | ObjectAttributes::ADMIN_WITH_POLICY
        };
        Self::new(PublicParameters::KeyedHash(KeyedHashScheme::Null))
            .with_object_attributes(attributes)
            .with_auth_policy(auth_policy)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::algorithm::{EccParameter, EccPoint};
    use crate::types::interface_types::SymmetricMode;
    use crate::types::marshal::{Marshal, Unmarshal};

    const RSA_STORAGE: &[u8] = &[
        0x00, 0x01, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x72, 0x00, 0x00, 0x00, 0x06, 0x00, 0x80, 0x00,
        0x43, 0x00, 0x10, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    const ECC_STORAGE: &[u8] = &[
        0x00, 0x23, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x72, 0x00, 0x00, 0x00, 0x06, 0x00, 0x80, 0x00,
        0x43, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
    ];
    const IDEVID: &[u8] = &[
        0x00, 0x23, 0x00, 0x0b, 0x00, 0x04, 0x00, 0x72, 0x00, 0x00, 0x00, 0x10, 0x00, 0x18, 0x00,
        0x0b, 0x00, 0x03, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
    ];
    const IAK: &[u8] = &[
        0x00, 0x23, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x72, 0x00, 0x00, 0x00, 0x10, 0x00, 0x18, 0x00,
        0x0b, 0x00, 0x03, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
    ];
    const SEAL: &[u8] = &[
        0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x04, 0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
    ];

    #[test]
    fn templates_are_byte_exact() {
        assert_eq!(
            PublicBuilder::rsa_storage(2048).unwrap().to_tpm_bytes(),
            RSA_STORAGE
        );
        assert_eq!(
            PublicBuilder::ecc_storage(EccCurve::NistP256)
                .unwrap()
                .to_tpm_bytes(),
            ECC_STORAGE
        );
        assert_eq!(
            crate::types::PrimaryTemplate::IdevidEccNistP256
                .to_public()
                .unwrap()
                .to_tpm_bytes(),
            IDEVID
        );
        assert_eq!(
            crate::types::PrimaryTemplate::IakEccNistP256
                .to_public()
                .unwrap()
                .to_tpm_bytes(),
            IAK
        );
        assert_eq!(
            PublicBuilder::sealed_data(Digest::default())
                .unwrap()
                .to_tpm_bytes(),
            SEAL
        );
        let policy = PublicBuilder::sealed_data(Digest::try_from(vec![7u8; 32]).unwrap()).unwrap();
        assert_eq!(policy.object_attributes().bits(), 0x0000_0492);
        assert_eq!(policy.auth_policy().len(), 32);
    }

    #[test]
    fn decode_round_trips_all_templates() {
        for raw in [RSA_STORAGE, ECC_STORAGE, IDEVID, IAK, SEAL] {
            let p = Public::from_tpm_bytes(raw).unwrap();
            assert_eq!(p.to_tpm_bytes(), raw);
            let b = p.to_tpm2b_bytes();
            assert_eq!(Public::from_tpm2b_bytes(&b).unwrap(), p);
            assert_eq!(p.name_alg(), HashingAlgorithm::Sha256);
        }
        let p = Public::from_tpm_bytes(IDEVID).unwrap();
        assert_eq!(p.object_type().value(), TPM_ALG_ECC);
        assert!(p
            .object_attributes()
            .contains(ObjectAttributes::SIGN_ENCRYPT));
        assert!(matches!(p.unique(), PublicUnique::Ecc(_)));
        assert!(matches!(
            p.parameters(),
            PublicParameters::Ecc {
                scheme: AsymmetricScheme::EcDsa(HashingAlgorithm::Sha256),
                ..
            }
        ));
    }

    #[test]
    fn name_is_name_alg_and_hash_of_raw() {
        let p = Public::from_tpm_bytes(SEAL).unwrap();
        let name = p.name().unwrap();
        assert_eq!(&name[..2], &[0x00, 0x0b]);
        assert_eq!(
            &name[2..],
            &crate::types::marshal::digest(HashingAlgorithm::Sha256, &[SEAL]).unwrap()[..]
        );
    }

    #[test]
    fn name_rejects_unsupported_hash() {
        for alg in [
            HashingAlgorithm::Sha1,
            HashingAlgorithm::Sha3_256,
            HashingAlgorithm::Sm3_256,
            HashingAlgorithm::Null,
        ] {
            let p = PublicBuilder::new(PublicParameters::KeyedHash(KeyedHashScheme::Null))
                .with_name_alg(alg)
                .build();
            if alg == HashingAlgorithm::Null {
                assert!(p.is_err());
                continue;
            }
            let err = p.unwrap().name();
            assert!(err.is_err(), "{alg}");
        }
        let mut raw = SEAL.to_vec();
        raw[2] = 0x00;
        raw[3] = 0x04;
        let p = Public::from_tpm_bytes(&raw).unwrap();
        assert_eq!(p.name_alg(), HashingAlgorithm::Sha1);
        assert!(p.name().is_err());
    }

    #[test]
    fn decode_rejects_bad_input() {
        assert!(Public::from_tpm_bytes(&SEAL[..SEAL.len() - 1]).is_err());
        let mut bad = SEAL.to_vec();
        bad[1] = 0x99;
        assert!(Public::from_tpm_bytes(&bad).is_err());
        let mut trailing = SEAL.to_vec();
        trailing.push(0);
        assert!(Public::from_tpm_bytes(&trailing).is_err());
        assert!(Public::from_tpm2b_bytes(&[0, 0]).is_err());
    }

    #[test]
    fn builder_validation_and_symcipher() {
        let err = PublicBuilder::new(PublicParameters::KeyedHash(KeyedHashScheme::Null))
            .with_unique(PublicUnique::Rsa(PublicKeyRsa::default()))
            .build();
        assert!(err.is_err());
        let err = PublicBuilder::new(PublicParameters::KeyedHash(KeyedHashScheme::Null))
            .with_name_alg(HashingAlgorithm::Null)
            .build();
        assert!(err.is_err());
        let sym = PublicBuilder::new(PublicParameters::SymCipher(
            SymmetricDefinition::AES_128_CFB,
        ))
        .with_object_attributes(ObjectAttributes::DECRYPT | ObjectAttributes::SIGN_ENCRYPT)
        .build()
        .unwrap();
        assert_eq!(Public::from_tpm_bytes(&sym.to_tpm_bytes()).unwrap(), sym);
        let hmac = PublicBuilder::new(PublicParameters::KeyedHash(KeyedHashScheme::Hmac(
            HashingAlgorithm::Sha256,
        )))
        .build()
        .unwrap();
        assert_eq!(Public::from_tpm_bytes(&hmac.to_tpm_bytes()).unwrap(), hmac);
        let xor = PublicBuilder::new(PublicParameters::KeyedHash(KeyedHashScheme::Xor {
            hash: HashingAlgorithm::Sha256,
            kdf: AlgorithmId::new(TPM_ALG_KDF1_SP800_108),
        }))
        .build()
        .unwrap();
        assert_eq!(Public::from_tpm_bytes(&xor.to_tpm_bytes()).unwrap(), xor);
    }

    #[test]
    fn schemes_round_trip() {
        let h = HashingAlgorithm::Sha256;
        for s in [
            AsymmetricScheme::Null,
            AsymmetricScheme::RsaSsa(h),
            AsymmetricScheme::RsaEs,
            AsymmetricScheme::RsaPss(h),
            AsymmetricScheme::Oaep(h),
            AsymmetricScheme::EcDsa(h),
            AsymmetricScheme::EcDh(h),
            AsymmetricScheme::EcDaa { hash: h, count: 3 },
            AsymmetricScheme::Sm2(h),
            AsymmetricScheme::EcSchnorr(h),
            AsymmetricScheme::EcMqv(h),
        ] {
            assert_eq!(
                AsymmetricScheme::from_tpm_bytes(&s.to_tpm_bytes()).unwrap(),
                s
            );
        }
        assert!(AsymmetricScheme::from_tpm_bytes(&[0, 0x99, 0, 0x0b]).is_err());
        for k in [
            KdfScheme::Null,
            KdfScheme::Mgf1(h),
            KdfScheme::Kdf1Sp800_56a(h),
            KdfScheme::Kdf2(h),
            KdfScheme::Kdf1Sp800_108(h),
        ] {
            assert_eq!(KdfScheme::from_tpm_bytes(&k.to_tpm_bytes()).unwrap(), k);
        }
        assert!(KdfScheme::from_tpm_bytes(&[0, 0x99, 0, 0x0b]).is_err());
        for s in [
            SymmetricDefinition::Null,
            SymmetricDefinition::Xor(h),
            SymmetricDefinition::AES_128_CFB,
            SymmetricDefinition::Sm4 {
                key_bits: 128,
                mode: SymmetricMode::Cfb,
            },
            SymmetricDefinition::Camellia {
                key_bits: 128,
                mode: SymmetricMode::Cfb,
            },
        ] {
            assert_eq!(
                SymmetricDefinition::from_tpm_bytes(&s.to_tpm_bytes()).unwrap(),
                s
            );
        }
        assert!(SymmetricDefinition::from_tpm_bytes(&[0, 0x99]).is_err());
        assert!(KeyedHashScheme::decode(&mut Reader::new(&[0, 0x99])).is_err());
        let pt = EccPoint {
            x: EccParameter::try_from(vec![1u8]).unwrap(),
            y: EccParameter::default(),
        };
        assert_eq!(EccPoint::from_tpm_bytes(&pt.to_tpm_bytes()).unwrap(), pt);
    }
}
