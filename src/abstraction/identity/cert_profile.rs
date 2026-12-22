//! IDevID / IAK certificate profile fields (v1.10r9 §8).

use x509_parser::asn1_rs::{Any, Class, FromDer, Oid, Tag};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::*;

use crate::abstraction::identity::IdentityKind;
use crate::command::error::{Error, Result};

/// `hwType` for TPM 2.0 in a hardwareModuleName (§8).
pub const OID_TCG_HW_TYPE_TPM2: &str = "2.23.133.1.2";
/// `tcg-cap-verifiedTPMResidency` certificate policy (§8.2 Table 29).
pub const OID_TCG_CAP_VERIFIED_TPM_RESIDENCY: &str = "2.23.133.11.1.1";
/// `tcg-cap-verifiedTPMFixed` certificate policy (§8.2 Table 29).
pub const OID_TCG_CAP_VERIFIED_TPM_FIXED: &str = "2.23.133.11.1.2";
/// `tcg-cap-verifiedTPMRestricted` certificate policy (§8.2 Table 29).
pub const OID_TCG_CAP_VERIFIED_TPM_RESTRICTED: &str = "2.23.133.11.1.3";
/// `tcg-cap-intendedUseDevID` certificate policy (§8.2 Table 29).
pub const OID_TCG_CAP_INTENDED_USE_DEVID: &str = "2.23.133.11.1.4";
/// `tcg-on-ekPermIdSha256` PermanentIdentifier assigner (§8 Table 28).
pub const OID_TCG_ON_EK_PERM_ID_SHA256: &str = "2.23.133.12.1";
/// `tcg-on-ekPermIdSha384` PermanentIdentifier assigner (§8 Table 28).
pub const OID_TCG_ON_EK_PERM_ID_SHA384: &str = "2.23.133.12.2";

const OID_ON_PERMANENT_IDENTIFIER: &str = "1.3.6.1.5.5.7.8.3";
const OID_ON_HARDWARE_MODULE_NAME: &str = "1.3.6.1.5.5.7.8.4";
const OID_AT_SERIAL_NUMBER: &str = "2.5.4.5";
const OID_KP_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
const OID_KP_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const OID_KP_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const OID_KP_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";
const OID_KP_TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
const OID_KP_OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
const OID_ANY_EXTENDED_KEY_USAGE: &str = "2.5.29.37.0";

/// RFC 4108 `HardwareModuleName` from a subjectAltName otherName.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareModuleName {
    /// `hwType` OID ([`OID_TCG_HW_TYPE_TPM2`] for a TPM 2.0).
    pub hw_type: String,
    /// `hwSerialNum` octets.
    pub hw_serial_num: Vec<u8>,
}

/// RFC 4043 `PermanentIdentifier` from a subjectAltName otherName.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermanentIdentifier {
    /// `identifierValue`.
    pub identifier_value: Option<String>,
    /// `assigner` OID.
    pub assigner: Option<String>,
}

/// §8 profile fields of an IDevID or IAK certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevIdCertificateProfile {
    /// Subject `serialNumber` attribute (device serial, not the certificate serial).
    pub subject_serial_number: Option<String>,
    /// First hardwareModuleName in subjectAltName.
    pub hardware_module_name: Option<HardwareModuleName>,
    /// First permanentIdentifier in subjectAltName.
    pub permanent_identifier: Option<PermanentIdentifier>,
    /// `true` when the certificatePolicies extension is present.
    pub certificate_policies_present: bool,
    /// certificatePolicies `policyIdentifier` OIDs, in certificate order.
    pub certificate_policies: Vec<String>,
    /// extendedKeyUsage OIDs.
    pub extended_key_usage: Vec<String>,
}

impl DevIdCertificateProfile {
    /// Check the fields §8 requires of an IAK or IDevID certificate.
    ///
    /// Requires a hardwareModuleName with `hwType` [`OID_TCG_HW_TYPE_TPM2`] and
    /// a non-empty `hwSerialNum`, and a certificatePolicies extension. An IAK
    /// must carry [`OID_TCG_CAP_VERIFIED_TPM_RESTRICTED`]. Either kind is
    /// rejected when it combines `verifiedTPMRestricted` with
    /// `verifiedTPMFixed` or `intendedUseDevID`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] naming the first failed check, including
    /// for [`IdentityKind::EkEcc`], which has no §8 profile.
    pub fn require_profile(&self, kind: IdentityKind) -> Result<()> {
        if kind == IdentityKind::EkEcc {
            return Err(Error::invalid("EK certificates have no DevID profile"));
        }
        match &self.hardware_module_name {
            Some(hmn) if hmn.hw_type == OID_TCG_HW_TYPE_TPM2 && !hmn.hw_serial_num.is_empty() => {}
            Some(_) => return Err(Error::invalid("hardwareModuleName is not a TPM 2.0")),
            None => return Err(Error::invalid("subjectAltName lacks hardwareModuleName")),
        }
        if !self.certificate_policies_present {
            return Err(Error::invalid("certificatePolicies extension missing"));
        }
        let has = |oid: &str| self.certificate_policies.iter().any(|p| p == oid);
        let restricted = has(OID_TCG_CAP_VERIFIED_TPM_RESTRICTED);
        if restricted
            && (has(OID_TCG_CAP_VERIFIED_TPM_FIXED) || has(OID_TCG_CAP_INTENDED_USE_DEVID))
        {
            return Err(Error::invalid(
                "verifiedTPMRestricted combined with verifiedTPMFixed or intendedUseDevID",
            ));
        }
        if kind == IdentityKind::IakEcc && !restricted {
            return Err(Error::invalid(
                "IAK certificate lacks verifiedTPMRestricted",
            ));
        }
        Ok(())
    }
}

/// Parse the §8 profile fields from certificate DER.
///
/// Absent fields stay `None` or empty; use
/// [`DevIdCertificateProfile::require_profile`] to enforce them.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] for invalid certificate DER, an
/// unparseable extension, or a malformed hardwareModuleName or
/// permanentIdentifier.
pub fn parse_devid_certificate_profile(der: &[u8]) -> Result<DevIdCertificateProfile> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|_| Error::invalid("invalid X.509 certificate DER"))?;
    let subject_serial_number = cert
        .subject()
        .iter_attributes()
        .find(|a| a.attr_type().to_id_string() == OID_AT_SERIAL_NUMBER)
        .map(|a| {
            a.as_str()
                .map(str::to_owned)
                .map_err(|_| Error::invalid("subject serialNumber is not a string"))
        })
        .transpose()?;

    let mut profile = DevIdCertificateProfile {
        subject_serial_number,
        hardware_module_name: None,
        permanent_identifier: None,
        certificate_policies_present: false,
        certificate_policies: Vec::new(),
        extended_key_usage: Vec::new(),
    };
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    if let GeneralName::OtherName(oid, value) = name {
                        read_other_name(&mut profile, oid, value)?;
                    }
                }
            }
            ParsedExtension::CertificatePolicies(policies) => {
                profile.certificate_policies_present = true;
                profile.certificate_policies = policies
                    .iter()
                    .map(|p| p.policy_id.to_id_string())
                    .collect();
            }
            ParsedExtension::ExtendedKeyUsage(eku) => {
                profile.extended_key_usage = [
                    (eku.any, OID_ANY_EXTENDED_KEY_USAGE),
                    (eku.server_auth, OID_KP_SERVER_AUTH),
                    (eku.client_auth, OID_KP_CLIENT_AUTH),
                    (eku.code_signing, OID_KP_CODE_SIGNING),
                    (eku.email_protection, OID_KP_EMAIL_PROTECTION),
                    (eku.time_stamping, OID_KP_TIME_STAMPING),
                    (eku.ocsp_signing, OID_KP_OCSP_SIGNING),
                ]
                .into_iter()
                .filter(|(set, _)| *set)
                .map(|(_, oid)| oid.to_owned())
                .chain(eku.other.iter().map(Oid::to_id_string))
                .collect();
            }
            ParsedExtension::ParseError { .. } => {
                return Err(Error::invalid("certificate extension parse failed"));
            }
            _ => {}
        }
    }
    Ok(profile)
}

fn read_other_name(
    profile: &mut DevIdCertificateProfile,
    oid: &Oid<'_>,
    value: &[u8],
) -> Result<()> {
    let id = oid.to_id_string();
    if id == OID_ON_HARDWARE_MODULE_NAME && profile.hardware_module_name.is_none() {
        let fields = sequence_fields(explicit_value(value)?)?;
        let [hw_type, serial] = fields.as_slice() else {
            return Err(Error::invalid("hardwareModuleName field count"));
        };
        let hw_type = Oid::try_from(hw_type.clone())
            .map_err(|_| Error::invalid("hardwareModuleName hwType"))?;
        let serial = <&[u8]>::try_from(serial.clone())
            .map_err(|_| Error::invalid("hardwareModuleName hwSerialNum"))?;
        profile.hardware_module_name = Some(HardwareModuleName {
            hw_type: hw_type.to_id_string(),
            hw_serial_num: serial.to_vec(),
        });
    } else if id == OID_ON_PERMANENT_IDENTIFIER && profile.permanent_identifier.is_none() {
        let mut identifier = PermanentIdentifier {
            identifier_value: None,
            assigner: None,
        };
        for field in sequence_fields(explicit_value(value)?)? {
            if field.tag() == Tag::Utf8String && identifier.identifier_value.is_none() {
                let text = <&str>::try_from(field)
                    .map_err(|_| Error::invalid("permanentIdentifier identifierValue"))?;
                identifier.identifier_value = Some(text.to_owned());
            } else if field.tag() == Tag::Oid && identifier.assigner.is_none() {
                let assigner = Oid::try_from(field)
                    .map_err(|_| Error::invalid("permanentIdentifier assigner"))?;
                identifier.assigner = Some(assigner.to_id_string());
            } else {
                return Err(Error::invalid("permanentIdentifier field"));
            }
        }
        profile.permanent_identifier = Some(identifier);
    }
    Ok(())
}

/// Inner bytes of the otherName `[0] EXPLICIT` value.
fn explicit_value(value: &[u8]) -> Result<&[u8]> {
    match Any::from_der(value) {
        Ok((rest, any))
            if rest.is_empty() && any.class() == Class::ContextSpecific && any.tag() == Tag(0) =>
        {
            Ok(any.data)
        }
        _ => Err(Error::invalid("otherName value is not [0] EXPLICIT")),
    }
}

fn sequence_fields(der: &[u8]) -> Result<Vec<Any<'_>>> {
    let (rest, seq) = Any::from_der(der).map_err(|_| Error::invalid("otherName SEQUENCE"))?;
    if !rest.is_empty() || seq.tag() != Tag::Sequence {
        return Err(Error::invalid("otherName SEQUENCE"));
    }
    let mut body = seq.data;
    let mut fields = Vec::new();
    while !body.is_empty() {
        let (rest, field) = Any::from_der(body).map_err(|_| Error::invalid("otherName field"))?;
        fields.push(field);
        body = rest;
    }
    Ok(fields)
}
