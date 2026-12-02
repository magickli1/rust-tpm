use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::marshal::{Decode, Encode, Reader};

/// `TPM_CAP` capability group.
#[doc(alias = "TPM_CAP")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CapabilityType {
    /// `TPM_CAP_ALGS`
    Algorithms = TPM_CAP_ALGS,
    /// `TPM_CAP_HANDLES`
    Handles = TPM_CAP_HANDLES,
    /// `TPM_CAP_COMMANDS`
    Commands = TPM_CAP_COMMANDS,
    /// `TPM_CAP_PP_COMMANDS`
    PpCommands = TPM_CAP_PP_COMMANDS,
    /// `TPM_CAP_AUDIT_COMMANDS`
    AuditCommands = TPM_CAP_AUDIT_COMMANDS,
    /// `TPM_CAP_PCRS`
    AssignedPcr = TPM_CAP_PCRS,
    /// `TPM_CAP_TPM_PROPERTIES`
    TpmProperties = TPM_CAP_TPM_PROPERTIES,
    /// `TPM_CAP_PCR_PROPERTIES`
    PcrProperties = TPM_CAP_PCR_PROPERTIES,
    /// `TPM_CAP_ECC_CURVES`
    EccCurves = TPM_CAP_ECC_CURVES,
    /// `TPM_CAP_AUTH_POLICIES`
    AuthPolicies = TPM_CAP_AUTH_POLICIES,
    /// `TPM_CAP_ACT`
    Act = TPM_CAP_ACT,
    /// `TPM_CAP_VENDOR_PROPERTY`
    VendorProperty = TPM_CAP_VENDOR_PROPERTY,
}

impl Encode for CapabilityType {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u32).encode(out);
    }
}

impl Decode for CapabilityType {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u32()? {
            TPM_CAP_ALGS => Self::Algorithms,
            TPM_CAP_HANDLES => Self::Handles,
            TPM_CAP_COMMANDS => Self::Commands,
            TPM_CAP_PP_COMMANDS => Self::PpCommands,
            TPM_CAP_AUDIT_COMMANDS => Self::AuditCommands,
            TPM_CAP_PCRS => Self::AssignedPcr,
            TPM_CAP_TPM_PROPERTIES => Self::TpmProperties,
            TPM_CAP_PCR_PROPERTIES => Self::PcrProperties,
            TPM_CAP_ECC_CURVES => Self::EccCurves,
            TPM_CAP_AUTH_POLICIES => Self::AuthPolicies,
            TPM_CAP_ACT => Self::Act,
            TPM_CAP_VENDOR_PROPERTY => Self::VendorProperty,
            _ => return Err(Error::invalid("unknown capability type")),
        })
    }
}
