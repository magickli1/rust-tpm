//! IDevID / IAK certificate profile fields (v1.10r9 §8).

use rust_tpm::abstraction::identity::{
    parse_devid_certificate_profile, pem_to_der, DevIdCertificateProfile, HardwareModuleName,
    OID_TCG_CAP_INTENDED_USE_DEVID, OID_TCG_CAP_VERIFIED_TPM_FIXED,
    OID_TCG_CAP_VERIFIED_TPM_RESIDENCY, OID_TCG_CAP_VERIFIED_TPM_RESTRICTED, OID_TCG_HW_TYPE_TPM2,
    OID_TCG_ON_EK_PERM_ID_SHA256,
};
use rust_tpm::IdentityKind;

const CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const HW_SERIAL: &[u8] = b"SMPL:5C8C9ECC59DF317D1FDA3F97FA1A058EE2B3ED3A:0A1B2C3D";
const PERM_ID: &str = "3d2a7e5f0c1b9a8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d";

fn profile(pem: &str) -> DevIdCertificateProfile {
    parse_devid_certificate_profile(&pem_to_der(pem.as_bytes()).unwrap()).unwrap()
}

fn check_identifiers(p: &DevIdCertificateProfile) {
    assert_eq!(p.subject_serial_number.as_deref(), Some("DEV-SN-0001"));
    let hmn = p.hardware_module_name.as_ref().unwrap();
    assert_eq!(hmn.hw_type, OID_TCG_HW_TYPE_TPM2);
    assert_eq!(hmn.hw_serial_num, HW_SERIAL);
    let perm = p.permanent_identifier.as_ref().unwrap();
    assert_eq!(perm.identifier_value.as_deref(), Some(PERM_ID));
    assert_eq!(perm.assigner.as_deref(), Some(OID_TCG_ON_EK_PERM_ID_SHA256));
    assert!(p.certificate_policies_present);
}

#[test]
fn iak_sample_carries_restricted_policy_and_tpm_hardware_module_name() {
    let iak = profile(include_str!("../testdata/iak-sample.pem"));
    check_identifiers(&iak);
    assert_eq!(
        iak.certificate_policies,
        [
            OID_TCG_CAP_VERIFIED_TPM_RESIDENCY,
            OID_TCG_CAP_VERIFIED_TPM_RESTRICTED
        ]
    );
    assert!(iak.extended_key_usage.is_empty());
    iak.require_profile(IdentityKind::IakEcc).unwrap();
}

#[test]
fn idevid_sample_carries_fixed_policy_and_client_auth() {
    let idevid = profile(include_str!("../testdata/idevid-sample.pem"));
    check_identifiers(&idevid);
    assert_eq!(
        idevid.certificate_policies,
        [
            OID_TCG_CAP_VERIFIED_TPM_RESIDENCY,
            OID_TCG_CAP_VERIFIED_TPM_FIXED,
            OID_TCG_CAP_INTENDED_USE_DEVID
        ]
    );
    assert_eq!(idevid.extended_key_usage, [CLIENT_AUTH]);
    idevid.require_profile(IdentityKind::IdevidEcc).unwrap();
    assert!(idevid.require_profile(IdentityKind::IakEcc).is_err());
    assert!(idevid.require_profile(IdentityKind::EkEcc).is_err());
}

#[test]
fn certificate_without_profile_extensions_fails_the_profile_check() {
    let plain = profile(include_str!("../testdata/selfsigned.pem"));
    assert_eq!(plain.hardware_module_name, None);
    assert_eq!(plain.permanent_identifier, None);
    assert!(!plain.certificate_policies_present);
    assert!(plain.require_profile(IdentityKind::IdevidEcc).is_err());
    assert!(parse_devid_certificate_profile(&[0x30, 0x00]).is_err());
}

#[test]
fn profile_check_rejects_wrong_hw_type_missing_policies_and_conflicting_policies() {
    let good = profile(include_str!("../testdata/iak-sample.pem"));

    let mut wrong_type = good.clone();
    wrong_type.hardware_module_name = Some(HardwareModuleName {
        hw_type: "2.23.133.1.1".into(),
        hw_serial_num: HW_SERIAL.to_vec(),
    });
    assert!(wrong_type.require_profile(IdentityKind::IakEcc).is_err());

    let mut no_policies = good.clone();
    no_policies.certificate_policies_present = false;
    no_policies.certificate_policies.clear();
    assert!(no_policies
        .require_profile(IdentityKind::IdevidEcc)
        .is_err());

    let mut conflicting = good;
    conflicting
        .certificate_policies
        .push(OID_TCG_CAP_VERIFIED_TPM_FIXED.into());
    assert!(conflicting.require_profile(IdentityKind::IakEcc).is_err());
    assert!(conflicting
        .require_profile(IdentityKind::IdevidEcc)
        .is_err());
}
