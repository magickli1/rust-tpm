//! Capability structures (`TPMS_CAPABILITY_DATA`).

use crate::types::constants::*;
use crate::types::error::Result;
use crate::types::interface_types::EccCurve;
use crate::types::marshal::{decode_list, encode_list, impl_marshal, Decode, Encode, Reader};
use crate::types::structures::lists::PcrSelectionList;
use crate::types::structures::property::{
    ActData, AlgorithmProperty, TaggedPcrSelect, TaggedPolicy, TaggedProperty,
};

const MAX_CAP_ENTRIES: usize = 1024;
// TPMA_CC fields shared with TPM_CC: the vendor bit and commandIndex.
const COMMAND_CODE_MASK: u32 = 0x2000_FFFF;

/// Decoded `TPMS_CAPABILITY_DATA`.
#[doc(alias = "TPMS_CAPABILITY_DATA")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CapabilityData {
    /// `TPM_CAP_ALGS`
    Algorithms(Vec<AlgorithmProperty>),
    /// `TPM_CAP_HANDLES`
    Handles(Vec<u32>),
    /// `TPM_CAP_COMMANDS` (`TPMA_CC` values)
    Commands(Vec<u32>),
    /// `TPM_CAP_PP_COMMANDS`
    PpCommands(Vec<u32>),
    /// `TPM_CAP_AUDIT_COMMANDS`
    AuditCommands(Vec<u32>),
    /// `TPM_CAP_PCRS`
    AssignedPcr(PcrSelectionList),
    /// `TPM_CAP_TPM_PROPERTIES`
    TpmProperties(Vec<TaggedProperty>),
    /// `TPM_CAP_PCR_PROPERTIES`
    PcrProperties(Vec<TaggedPcrSelect>),
    /// `TPM_CAP_ECC_CURVES`
    EccCurves(Vec<EccCurve>),
    /// `TPM_CAP_AUTH_POLICIES`
    AuthPolicies(Vec<TaggedPolicy>),
    /// `TPM_CAP_ACT`
    Act(Vec<ActData>),
    /// Other capability groups (vendor): raw union bytes.
    Unknown {
        /// `TPM_CAP` value.
        capability: u32,
        /// Marshaled `TPMU_CAPABILITIES`.
        raw: Vec<u8>,
    },
}

impl CapabilityData {
    /// Whether this page has no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of entries (for paging).
    pub fn len(&self) -> usize {
        match self {
            Self::Algorithms(v) => v.len(),
            Self::Handles(v) | Self::Commands(v) | Self::PpCommands(v) | Self::AuditCommands(v) => {
                v.len()
            }
            Self::AssignedPcr(v) => v.selections().len(),
            Self::TpmProperties(v) => v.len(),
            Self::PcrProperties(v) => v.len(),
            Self::EccCurves(v) => v.len(),
            Self::AuthPolicies(v) => v.len(),
            Self::Act(v) => v.len(),
            Self::Unknown { .. } => 0,
        }
    }

    /// Property value to continue paging after this page, if pageable.
    pub fn next_property(&self) -> Option<u32> {
        let next = match self {
            Self::Algorithms(v) => u32::from(v.last()?.algorithm),
            Self::Handles(v) | Self::PpCommands(v) | Self::AuditCommands(v) => *v.last()?,
            Self::Commands(v) => *v.last()? & COMMAND_CODE_MASK,
            Self::TpmProperties(v) => v.last()?.property,
            Self::PcrProperties(v) => v.last()?.tag,
            Self::EccCurves(v) => u32::from(v.last()?.value()),
            Self::AuthPolicies(v) => v.last()?.handle,
            Self::Act(v) => v.last()?.handle,
            Self::AssignedPcr(_) | Self::Unknown { .. } => return None,
        };
        next.checked_add(1)
    }

    /// True when this payload is the requested `TPM_CAP` group.
    pub fn matches_capability(&self, requested: u32) -> bool {
        let got = match self {
            Self::Algorithms(_) => TPM_CAP_ALGS,
            Self::Handles(_) => TPM_CAP_HANDLES,
            Self::Commands(_) => TPM_CAP_COMMANDS,
            Self::PpCommands(_) => TPM_CAP_PP_COMMANDS,
            Self::AuditCommands(_) => TPM_CAP_AUDIT_COMMANDS,
            Self::AssignedPcr(_) => TPM_CAP_PCRS,
            Self::TpmProperties(_) => TPM_CAP_TPM_PROPERTIES,
            Self::PcrProperties(_) => TPM_CAP_PCR_PROPERTIES,
            Self::EccCurves(_) => TPM_CAP_ECC_CURVES,
            Self::AuthPolicies(_) => TPM_CAP_AUTH_POLICIES,
            Self::Act(_) => TPM_CAP_ACT,
            Self::Unknown { capability, .. } => *capability,
        };
        got == requested
    }

    /// Append `other` (same variant) to `self`.
    pub fn extend(&mut self, other: CapabilityData) {
        match (self, other) {
            (Self::Algorithms(a), Self::Algorithms(b)) => a.extend(b),
            (Self::Handles(a), Self::Handles(b))
            | (Self::Commands(a), Self::Commands(b))
            | (Self::PpCommands(a), Self::PpCommands(b))
            | (Self::AuditCommands(a), Self::AuditCommands(b)) => a.extend(b),
            (Self::TpmProperties(a), Self::TpmProperties(b)) => a.extend(b),
            (Self::PcrProperties(a), Self::PcrProperties(b)) => a.extend(b),
            (Self::EccCurves(a), Self::EccCurves(b)) => a.extend(b),
            (Self::AuthPolicies(a), Self::AuthPolicies(b)) => a.extend(b),
            (Self::Act(a), Self::Act(b)) => a.extend(b),
            _ => {}
        }
    }
}

impl Encode for CapabilityData {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Algorithms(v) => {
                TPM_CAP_ALGS.encode(out);
                encode_list(v, out);
            }
            Self::Handles(v) => {
                TPM_CAP_HANDLES.encode(out);
                encode_list(v, out);
            }
            Self::Commands(v) => {
                TPM_CAP_COMMANDS.encode(out);
                encode_list(v, out);
            }
            Self::PpCommands(v) => {
                TPM_CAP_PP_COMMANDS.encode(out);
                encode_list(v, out);
            }
            Self::AuditCommands(v) => {
                TPM_CAP_AUDIT_COMMANDS.encode(out);
                encode_list(v, out);
            }
            Self::AssignedPcr(v) => {
                TPM_CAP_PCRS.encode(out);
                v.encode(out);
            }
            Self::TpmProperties(v) => {
                TPM_CAP_TPM_PROPERTIES.encode(out);
                encode_list(v, out);
            }
            Self::PcrProperties(v) => {
                TPM_CAP_PCR_PROPERTIES.encode(out);
                encode_list(v, out);
            }
            Self::EccCurves(v) => {
                TPM_CAP_ECC_CURVES.encode(out);
                encode_list(v, out);
            }
            Self::AuthPolicies(v) => {
                TPM_CAP_AUTH_POLICIES.encode(out);
                encode_list(v, out);
            }
            Self::Act(v) => {
                TPM_CAP_ACT.encode(out);
                encode_list(v, out);
            }
            Self::Unknown { capability, raw } => {
                capability.encode(out);
                out.extend_from_slice(raw);
            }
        }
    }
}

impl Decode for CapabilityData {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let capability = r.u32()?;
        Ok(match capability {
            TPM_CAP_ALGS => Self::Algorithms(decode_list(r, MAX_CAP_ENTRIES)?),
            TPM_CAP_HANDLES => Self::Handles(decode_list(r, MAX_CAP_ENTRIES)?),
            TPM_CAP_COMMANDS => Self::Commands(decode_list(r, MAX_CAP_ENTRIES)?),
            TPM_CAP_PP_COMMANDS => Self::PpCommands(decode_list(r, MAX_CAP_ENTRIES)?),
            TPM_CAP_AUDIT_COMMANDS => Self::AuditCommands(decode_list(r, MAX_CAP_ENTRIES)?),
            TPM_CAP_PCRS => Self::AssignedPcr(PcrSelectionList::decode(r)?),
            TPM_CAP_TPM_PROPERTIES => Self::TpmProperties(decode_list(r, MAX_CAP_ENTRIES)?),
            TPM_CAP_PCR_PROPERTIES => Self::PcrProperties(decode_list(r, MAX_CAP_ENTRIES)?),
            TPM_CAP_ECC_CURVES => Self::EccCurves(decode_list(r, MAX_CAP_ENTRIES)?),
            TPM_CAP_AUTH_POLICIES => Self::AuthPolicies(decode_list(r, MAX_CAP_ENTRIES)?),
            TPM_CAP_ACT => Self::Act(decode_list(r, MAX_CAP_ENTRIES)?),
            _ => Self::Unknown {
                capability,
                raw: r.rest().to_vec(),
            },
        })
    }
}

impl_marshal!(CapabilityData);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ac::AcOutput;
    use crate::types::algorithm::AlgorithmDetailEcc;
    use crate::types::context::{ContextData, SavedContext};
    use crate::types::marshal::{Marshal, Unmarshal};

    fn cap(bytes: &[u8]) -> CapabilityData {
        CapabilityData::decode(&mut Reader::new(bytes)).unwrap()
    }

    #[test]
    fn decodes_capability_groups() {
        let props = cap(&[0, 0, 0, 6, 0, 0, 0, 1, 0, 0, 1, 0, 0x32, 0x2E, 0x30, 0]);
        assert_eq!(
            props,
            CapabilityData::TpmProperties(vec![TaggedProperty {
                property: 0x100,
                value: 0x322E_3000
            }])
        );
        assert_eq!(props.next_property(), Some(0x101));
        assert_eq!(props.len(), 1);
        let mut handles = cap(&[0, 0, 0, 1, 0, 0, 0, 1, 0x81, 0, 0, 1]);
        assert_eq!(handles.next_property(), Some(0x8100_0002));
        handles.extend(CapabilityData::Handles(vec![0x8100_0003]));
        assert_eq!(
            handles,
            CapabilityData::Handles(vec![0x8100_0001, 0x8100_0003])
        );
        let algs = cap(&[0, 0, 0, 0, 0, 0, 0, 1, 0, 0x0b, 0, 0, 0, 4]);
        assert_eq!(algs.next_property(), Some(0x0c));
        let cmds = cap(&[0, 0, 0, 2, 0, 0, 0, 1, 0x02, 0x40, 0x01, 0x44]);
        assert_eq!(cmds.next_property(), Some(0x145));
        let pcrs = cap(&[0, 0, 0, 5, 0, 0, 0, 1, 0, 0x0b, 3, 0xff, 0xff, 0xff]);
        assert_eq!(pcrs.next_property(), None);
        assert_eq!(pcrs.len(), 1);
        let pcr_props = cap(&[0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 3, 1, 2, 3]);
        assert_eq!(pcr_props.next_property(), Some(1));
        let curves = cap(&[0, 0, 0, 8, 0, 0, 0, 1, 0, 3]);
        assert_eq!(curves, CapabilityData::EccCurves(vec![EccCurve::NistP256]));
        assert_eq!(curves.next_property(), Some(4));
        let pp = cap(&[0, 0, 0, 3, 0, 0, 0, 0]);
        assert_eq!(pp.next_property(), None);
        let audit = cap(&[0, 0, 0, 4, 0, 0, 0, 0]);
        assert_eq!(audit.len(), 0);
        let policies = cap(&[0, 0, 0, 9, 0, 0, 0, 0]);
        assert!(matches!(policies, CapabilityData::AuthPolicies(ref v) if v.is_empty()));
        let act = cap(&[0, 0, 0, 0x0a, 0, 0, 0, 0]);
        assert!(matches!(act, CapabilityData::Act(ref v) if v.is_empty()));
        let unknown = cap(&[0, 0, 1, 0, 1, 2]);
        assert_eq!(
            unknown,
            CapabilityData::Unknown {
                capability: 0x100,
                raw: vec![1, 2]
            }
        );
        assert_eq!(unknown.len(), 0);
        assert_eq!(unknown.next_property(), None);
        assert!(CapabilityData::decode(&mut Reader::new(&[0, 0, 0, 1, 0, 0, 0x10, 0])).is_err());
    }

    #[test]
    fn saved_context_and_details() {
        let ctx = SavedContext {
            sequence: 1,
            saved_handle: 0x8000_0000,
            hierarchy: TPM_RH_OWNER,
            context_blob: ContextData::try_from(vec![1u8, 2]).unwrap(),
        };
        assert_eq!(
            SavedContext::from_tpm_bytes(&ctx.to_tpm_bytes()).unwrap(),
            ctx
        );
        let mut d = vec![0, 3, 1, 0, 0, 0x10, 0, 0x18, 0, 0x0b];
        d.extend(std::iter::repeat_n([0u8, 0], 7).flatten());
        let detail = AlgorithmDetailEcc::decode(&mut Reader::new(&d)).unwrap();
        assert_eq!(detail.key_size, 256);
        assert_eq!(detail.curve, EccCurve::NistP256);
        assert_eq!(
            AlgorithmDetailEcc::from_tpm_bytes(&detail.to_tpm_bytes()).unwrap(),
            detail
        );
        let component = AcOutput::decode(&mut Reader::new(&[0, 0, 0, 1, 0, 0, 0, 2])).unwrap();
        assert_eq!((component.tag, component.data), (1, 2));
        assert_eq!(
            AcOutput::from_tpm_bytes(&component.to_tpm_bytes()).unwrap(),
            component
        );
    }

    #[test]
    fn capability_data_round_trip() {
        let props = CapabilityData::TpmProperties(vec![TaggedProperty {
            property: 0x100,
            value: 0x322E_3000,
        }]);
        assert_eq!(
            CapabilityData::from_tpm_bytes(&props.to_tpm_bytes()).unwrap(),
            props
        );
        let handles = CapabilityData::Handles(vec![0x8100_0001]);
        assert_eq!(
            CapabilityData::from_tpm_bytes(&handles.to_tpm_bytes()).unwrap(),
            handles
        );
        let algs = CapabilityData::Algorithms(vec![AlgorithmProperty {
            algorithm: 0x0b,
            properties: 4,
        }]);
        assert_eq!(
            CapabilityData::from_tpm_bytes(&algs.to_tpm_bytes()).unwrap(),
            algs
        );
        let pcr_props = CapabilityData::PcrProperties(vec![TaggedPcrSelect {
            tag: 0,
            select: vec![1, 2, 3],
        }]);
        assert_eq!(
            CapabilityData::from_tpm_bytes(&pcr_props.to_tpm_bytes()).unwrap(),
            pcr_props
        );
        let curves = CapabilityData::EccCurves(vec![EccCurve::NistP256]);
        assert_eq!(
            CapabilityData::from_tpm_bytes(&curves.to_tpm_bytes()).unwrap(),
            curves
        );
        let unknown = CapabilityData::Unknown {
            capability: 0x100,
            raw: vec![1, 2],
        };
        assert_eq!(
            CapabilityData::from_tpm_bytes(&unknown.to_tpm_bytes()).unwrap(),
            unknown
        );

        let pp = CapabilityData::PpCommands(vec![0x144]);
        assert_eq!(
            CapabilityData::from_tpm_bytes(&pp.to_tpm_bytes()).unwrap(),
            pp
        );
        assert!(!pp.is_empty());
        let audit = CapabilityData::AuditCommands(vec![0x143]);
        assert_eq!(
            CapabilityData::from_tpm_bytes(&audit.to_tpm_bytes()).unwrap(),
            audit
        );
        let cmds = CapabilityData::Commands(vec![0x0240_0144]);
        assert_eq!(
            CapabilityData::from_tpm_bytes(&cmds.to_tpm_bytes()).unwrap(),
            cmds
        );
        assert_eq!(cmds.next_property(), Some(0x145));

        let mut algs = CapabilityData::Algorithms(vec![]);
        assert!(algs.is_empty());
        algs.extend(CapabilityData::Algorithms(vec![AlgorithmProperty {
            algorithm: 0x0b,
            properties: 1,
        }]));
        assert_eq!(algs.len(), 1);
        let mut props = CapabilityData::TpmProperties(vec![]);
        props.extend(CapabilityData::TpmProperties(vec![TaggedProperty {
            property: 1,
            value: 2,
        }]));
        assert_eq!(props.len(), 1);
        let mut pcr_props = CapabilityData::PcrProperties(vec![]);
        pcr_props.extend(CapabilityData::PcrProperties(vec![TaggedPcrSelect {
            tag: 3,
            select: vec![1],
        }]));
        assert_eq!(pcr_props.next_property(), Some(4));
        let mut curves = CapabilityData::EccCurves(vec![]);
        curves.extend(CapabilityData::EccCurves(vec![EccCurve::NistP256]));
        assert_eq!(curves.len(), 1);
        // Mismatched variants are a no-op.
        curves.extend(CapabilityData::Handles(vec![1]));
        assert_eq!(curves.len(), 1);

        let assigned = CapabilityData::AssignedPcr(
            PcrSelectionList::decode(&mut Reader::new(&[
                0, 0, 0, 1, 0, 0x0b, 3, 0xff, 0xff, 0xff,
            ]))
            .unwrap(),
        );
        assert_eq!(
            CapabilityData::from_tpm_bytes(&assigned.to_tpm_bytes()).unwrap(),
            assigned
        );
        assert_eq!(assigned.next_property(), None);
    }
}
