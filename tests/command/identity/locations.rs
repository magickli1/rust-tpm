//! Public API: certificate NV + persistent key location defaults.

use rust_tpm::abstraction::identity::{
    IdentityStorage, HANDLE_EK_ECC_PERSISTENT, HANDLE_IAK_PERSISTENT, HANDLE_IDEVID_PERSISTENT,
    NV_EK_CERT_ECC_NIST_P256_H2, NV_IAK_CERT_CHAIN_START, NV_IDEVID_CERT_CHAIN_START,
};
use rust_tpm::PrimaryTemplate;

#[test]
fn identity_storage_exposes_cert_nv_and_key_handle() {
    let ek = IdentityStorage::for_primary_template(PrimaryTemplate::EkEccNistP256H2);
    assert_eq!(ek.cert_nv_index, NV_EK_CERT_ECC_NIST_P256_H2);
    assert_eq!(ek.key_persistent, HANDLE_EK_ECC_PERSISTENT);

    let iak = IdentityStorage::iak_ecc_nist_p256();
    assert_eq!(iak.cert_nv_index, NV_IAK_CERT_CHAIN_START);
    assert_eq!(iak.key_persistent, HANDLE_IAK_PERSISTENT);

    let idev = IdentityStorage::idevid_ecc_nist_p256();
    assert_eq!(idev.cert_nv_index, NV_IDEVID_CERT_CHAIN_START);
    assert_eq!(idev.key_persistent, HANDLE_IDEVID_PERSISTENT);

    let custom = idev
        .with_cert_nv(0x01C9_00FE)
        .with_key_persistent(0x8102_00FE);
    assert_eq!(custom.cert_nv_index, 0x01C9_00FE);
    assert_eq!(custom.key_persistent, 0x8102_00FE);
}
