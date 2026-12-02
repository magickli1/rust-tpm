//! TPM attestation structures (`TPMS_ATTEST` / `TPMU_ATTEST`).

use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::interface_types::HashingAlgorithm;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::Digest;
use crate::types::structures::Name;
use crate::types::structures::PcrSelectionList;
use crate::types::structures::{ClockInfo, TimeInfo};
use crate::types::structures::{Data, MaxNvBuffer};

/// Type-specific attestation payload (`TPMU_ATTEST`).
#[doc(alias = "TPMU_ATTEST")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttestInfo {
    /// `TPMS_CERTIFY_INFO`.
    Certify {
        /// Certified object Name.
        name: Name,
        /// Qualified Name.
        qualified_name: Name,
    },
    /// `TPMS_QUOTE_INFO`.
    Quote {
        /// Quoted PCRs.
        pcr_select: PcrSelectionList,
        /// Digest of the selected PCRs.
        pcr_digest: Digest,
    },
    /// `TPMS_SESSION_AUDIT_INFO`.
    SessionAudit {
        /// Session was exclusive.
        exclusive_session: bool,
        /// Session audit digest.
        session_digest: Digest,
    },
    /// `TPMS_COMMAND_AUDIT_INFO`.
    CommandAudit {
        /// Audit counter.
        audit_counter: u64,
        /// Audit digest algorithm.
        digest_alg: HashingAlgorithm,
        /// Audit digest.
        audit_digest: Digest,
        /// Digest of audited command codes.
        command_digest: Digest,
    },
    /// `TPMS_TIME_ATTEST_INFO`.
    Time {
        /// Time info.
        time: TimeInfo,
        /// Firmware version.
        firmware_version: u64,
    },
    /// `TPMS_CREATION_INFO`.
    Creation {
        /// Object Name.
        object_name: Name,
        /// Creation hash.
        creation_hash: Digest,
    },
    /// `TPMS_NV_CERTIFY_INFO`.
    Nv {
        /// Index Name.
        index_name: Name,
        /// Offset.
        offset: u16,
        /// Certified contents.
        nv_contents: MaxNvBuffer,
    },
    /// `TPMS_NV_DIGEST_CERTIFY_INFO`.
    NvDigest {
        /// Index Name.
        index_name: Name,
        /// Digest of contents.
        nv_digest: Digest,
    },
}

/// Signed attestation structure (`TPMS_ATTEST`; `TPM2B_ATTEST` when sized).
///
/// Keeps the exact bytes the TPM signed ([`Attest::as_bytes`]).
#[doc(alias = "TPMS_ATTEST")]
#[doc(alias = "TPM2B_ATTEST")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attest {
    raw: Vec<u8>,
    attest_type: u16,
    qualified_signer: Name,
    extra_data: Data,
    clock_info: ClockInfo,
    firmware_version: u64,
    attested: AttestInfo,
}

impl Attest {
    /// Signed bytes (`TPMS_ATTEST`).
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }
    /// `TPM_ST_ATTEST_*` tag.
    pub fn attest_type(&self) -> u16 {
        self.attest_type
    }
    /// Qualified Name of the signing key.
    pub fn qualified_signer(&self) -> &Name {
        &self.qualified_signer
    }
    /// Caller-supplied qualifying data.
    pub fn extra_data(&self) -> &Data {
        &self.extra_data
    }
    /// Clock state.
    pub fn clock_info(&self) -> &ClockInfo {
        &self.clock_info
    }
    /// Firmware version.
    pub fn firmware_version(&self) -> u64 {
        self.firmware_version
    }
    /// Type-specific payload.
    pub fn attested(&self) -> &AttestInfo {
        &self.attested
    }
}

impl Encode for Attest {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.raw);
    }
}

impl Decode for Attest {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let start = r.position();
        if r.u32()? != TPM_GENERATED_VALUE {
            return Err(Error::invalid(
                "attestation magic is not TPM_GENERATED_VALUE",
            ));
        }
        let attest_type = r.u16()?;
        let qualified_signer = Name::decode(r)?;
        let extra_data = Data::decode(r)?;
        let clock_info = ClockInfo::decode(r)?;
        let firmware_version = r.u64()?;
        let attested = match attest_type {
            TPM_ST_ATTEST_CERTIFY => AttestInfo::Certify {
                name: Name::decode(r)?,
                qualified_name: Name::decode(r)?,
            },
            TPM_ST_ATTEST_QUOTE => AttestInfo::Quote {
                pcr_select: PcrSelectionList::decode(r)?,
                pcr_digest: Digest::decode(r)?,
            },
            TPM_ST_ATTEST_SESSION_AUDIT => AttestInfo::SessionAudit {
                exclusive_session: bool::decode(r)?,
                session_digest: Digest::decode(r)?,
            },
            TPM_ST_ATTEST_COMMAND_AUDIT => AttestInfo::CommandAudit {
                audit_counter: r.u64()?,
                digest_alg: HashingAlgorithm::decode(r)?,
                audit_digest: Digest::decode(r)?,
                command_digest: Digest::decode(r)?,
            },
            TPM_ST_ATTEST_TIME => AttestInfo::Time {
                time: TimeInfo::decode(r)?,
                firmware_version: r.u64()?,
            },
            TPM_ST_ATTEST_CREATION => AttestInfo::Creation {
                object_name: Name::decode(r)?,
                creation_hash: Digest::decode(r)?,
            },
            TPM_ST_ATTEST_NV => AttestInfo::Nv {
                index_name: Name::decode(r)?,
                offset: r.u16()?,
                nv_contents: MaxNvBuffer::decode(r)?,
            },
            TPM_ST_ATTEST_NV_DIGEST => AttestInfo::NvDigest {
                index_name: Name::decode(r)?,
                nv_digest: Digest::decode(r)?,
            },
            _ => return Err(Error::invalid("unknown attestation type")),
        };
        Ok(Self {
            raw: r.since(start).to_vec(),
            attest_type,
            qualified_signer,
            extra_data,
            clock_info,
            firmware_version,
            attested,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::types::marshal::{Marshal, Unmarshal};
    use crate::types::CreationData;

    pub(crate) fn header(ty: u16) -> Vec<u8> {
        let mut v = TPM_GENERATED_VALUE.to_be_bytes().to_vec();
        v.extend_from_slice(&ty.to_be_bytes());
        v.extend_from_slice(&[0, 2, 0x40, 0x00]); // qualifiedSigner
        v.extend_from_slice(&[0, 1, 0xEE]); // extraData
        v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0, 2, 1]);
        v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 9]);
        v
    }

    #[test]
    fn decodes_every_attest_type() {
        let bodies: &[(u16, &[u8])] = &[
            (TPM_ST_ATTEST_CERTIFY, &[0, 1, 1, 0, 1, 2]),
            (
                TPM_ST_ATTEST_QUOTE,
                &[0, 0, 0, 1, 0, 0x0b, 3, 1, 0, 0, 0, 1, 7],
            ),
            (TPM_ST_ATTEST_SESSION_AUDIT, &[1, 0, 0]),
            (
                TPM_ST_ATTEST_COMMAND_AUDIT,
                &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0x0b, 0, 0, 0, 0],
            ),
            (
                TPM_ST_ATTEST_TIME,
                &[
                    0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0,
                    0, 0, 0, 0, 0, 0, 1,
                ],
            ),
            (TPM_ST_ATTEST_CREATION, &[0, 0, 0, 0]),
            (TPM_ST_ATTEST_NV, &[0, 0, 0, 4, 0, 1, 0xAB]),
            (TPM_ST_ATTEST_NV_DIGEST, &[0, 0, 0, 0]),
        ];
        for (ty, body) in bodies {
            let mut raw = header(*ty);
            raw.extend_from_slice(body);
            let a = Attest::from_tpm_bytes(&raw).unwrap_or_else(|e| panic!("{ty:x}: {e}"));
            assert_eq!(a.as_bytes(), &raw[..]);
            assert_eq!(a.to_tpm_bytes(), raw);
            assert_eq!(a.attest_type(), *ty);
            assert_eq!(a.qualified_signer().as_bytes(), &[0x40, 0]);
            assert_eq!(a.extra_data().as_bytes(), &[0xEE]);
            assert_eq!(a.clock_info().clock, 5);
            assert!(a.clock_info().safe);
            assert_eq!(a.firmware_version(), 9);
        }
        let mut quote = header(TPM_ST_ATTEST_QUOTE);
        quote.extend_from_slice(bodies[1].1);
        let a = Attest::from_tpm_bytes(&quote).unwrap();
        match a.attested() {
            AttestInfo::Quote {
                pcr_select,
                pcr_digest,
            } => {
                assert_eq!(pcr_select.selections()[0].indices(), vec![0]);
                assert_eq!(pcr_digest.as_bytes(), &[7]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rejects_bad_magic_and_type() {
        let mut raw = header(TPM_ST_ATTEST_CREATION);
        raw.extend_from_slice(&[0, 0, 0, 0]);
        let mut bad = raw.clone();
        bad[0] = 0;
        assert!(Attest::from_tpm_bytes(&bad).is_err());
        let mut bad = raw.clone();
        bad[5] = 0x99;
        assert!(Attest::from_tpm_bytes(&bad).is_err());
        let t = TimeInfo::from_tpm_bytes(&[0; 25]).unwrap();
        assert_eq!(TimeInfo::from_tpm_bytes(&t.to_tpm_bytes()).unwrap(), t);
        assert!(CreationData::from_tpm_bytes(&[1, 2, 3]).is_err());
    }
}

impl_marshal!(Attest);
