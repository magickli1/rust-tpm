//! Certificate NV indexes and persistent key handles from TCG profiles.
//!
//! - **EK:** TCG EK Credential Profile — Low Range (L-1/L-2) and High Range
//!   (H-1…H-7) certificate indexes; optional Low-Range nonce/template indexes.
//! - **IDevID / IAK:** TCG *TPM 2.0 Keys for Device Identity and Attestation*
//!   v1.10r9 Table 2 (persistent handles) and Table 4 (certificate chains).
//!
//! Callers may always pass a different NV index or persistent handle; these
//! constants are the defaults used by [`super::IdentityStorage`].

// --- EK Low Range (EK Credential Profile §2.2.1.4) ---

/// EK certificate RSA-2048 (L-1).
pub const NV_EK_CERT_RSA: u32 = 0x01C0_0002;
/// EK nonce RSA (Low Range only).
pub const NV_EK_NONCE_RSA: u32 = 0x01C0_0003;
/// EK template RSA (Low Range).
pub const NV_EK_TEMPLATE_RSA: u32 = 0x01C0_0004;
/// EK certificate ECC NIST P-256 (L-2).
pub const NV_EK_CERT_ECC: u32 = 0x01C0_000A;
/// EK nonce ECC (Low Range only).
pub const NV_EK_NONCE_ECC: u32 = 0x01C0_000B;
/// EK template ECC (Low Range).
pub const NV_EK_TEMPLATE_ECC: u32 = 0x01C0_000C;

// --- EK High Range certificates (EK Credential Profile §2.2.1.5.1) ---
// Even indexes hold certificates; optional template is the next odd index.

/// EK certificate RSA-2048 (H-1).
pub const NV_EK_CERT_RSA2048_H1: u32 = 0x01C0_0012;
/// EK certificate ECC NIST P-256 (H-2).
pub const NV_EK_CERT_ECC_NIST_P256_H2: u32 = 0x01C0_0014;
/// EK certificate ECC NIST P-384 (H-3).
pub const NV_EK_CERT_ECC_NIST_P384_H3: u32 = 0x01C0_0016;
/// EK certificate ECC NIST P-521 (H-4).
pub const NV_EK_CERT_ECC_NIST_P521_H4: u32 = 0x01C0_0018;
/// EK certificate ECC SM2 P-256 (H-5).
pub const NV_EK_CERT_ECC_SM2_P256_H5: u32 = 0x01C0_001A;
/// EK certificate RSA-3072 (H-6).
pub const NV_EK_CERT_RSA3072_H6: u32 = 0x01C0_001C;
/// EK certificate RSA-4096 (H-7).
pub const NV_EK_CERT_RSA4096_H7: u32 = 0x01C0_001E;

// --- Device Identity certificates ---

/// First NV index of the IAK certificate chain (v1.10r9 Table 4).
pub const NV_IAK_CERT_CHAIN_START: u32 = 0x01C9_0100;
/// Last NV index of the IAK certificate chain (v1.10r9 Table 4).
pub const NV_IAK_CERT_CHAIN_END: u32 = 0x01C9_01FF;
/// First NV index of the IDevID certificate chain (v1.10r9 Table 4).
pub const NV_IDEVID_CERT_CHAIN_START: u32 = 0x01C9_0200;
/// Last NV index of the IDevID certificate chain (v1.10r9 Table 4).
pub const NV_IDEVID_CERT_CHAIN_END: u32 = 0x01C9_02FF;
/// Provisioning Guidance single IDevID certificate index.
///
/// Not the Table 4 default. Pass it through [`super::IdentityStorage::with_cert_nv`]
/// when a platform still uses this slot.
pub const NV_IDEVID_CERT_PROVISIONING_GUIDANCE: u32 = 0x01C9_0000;

// --- Persistent key handles ---

/// EK persistent handle from TCG Provisioning Guidance Table 2 (`0x81010001`).
///
/// Often used with the RSA-2048 EK / Low-Range RSA certificate.
pub const HANDLE_EK_PERSISTENT_TCG: u32 = 0x8101_0001;
/// Common ECC EK persistent handle (`0x81010000`).
pub const HANDLE_EK_ECC_PERSISTENT: u32 = 0x8101_0000;
/// IDevID persistent key (TCG Provisioning Guidance Table 2).
pub const HANDLE_IDEVID_PERSISTENT: u32 = 0x8102_0000;
/// IAK persistent key (v1.10r9 Table 2).
pub const HANDLE_IAK_PERSISTENT: u32 = 0x8102_0001;

/// Optional High-Range EK template NV index (certificate index + 1), when present.
#[must_use]
pub const fn ek_high_range_template_nv(cert_nv: u32) -> u32 {
    cert_nv.wrapping_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ek_ranges_and_devid_defaults() {
        assert_eq!(NV_EK_CERT_ECC, 0x01C0_000A);
        assert_eq!(NV_EK_CERT_RSA2048_H1, 0x01C0_0012);
        assert_eq!(NV_EK_CERT_RSA4096_H7, 0x01C0_001E);
        assert_eq!(
            ek_high_range_template_nv(NV_EK_CERT_ECC_NIST_P256_H2),
            0x01C0_0015
        );
        assert_eq!(NV_IAK_CERT_CHAIN_START, 0x01C9_0100);
        assert_eq!(NV_IAK_CERT_CHAIN_END, 0x01C9_01FF);
        assert_eq!(NV_IDEVID_CERT_CHAIN_START, 0x01C9_0200);
        assert_eq!(NV_IDEVID_CERT_CHAIN_END, 0x01C9_02FF);
        assert_eq!(NV_IDEVID_CERT_PROVISIONING_GUIDANCE, 0x01C9_0000);
        assert_eq!(HANDLE_EK_PERSISTENT_TCG, 0x8101_0001);
        assert_eq!(HANDLE_EK_ECC_PERSISTENT, 0x8101_0000);
        assert_eq!(HANDLE_IDEVID_PERSISTENT, 0x8102_0000);
        assert_eq!(HANDLE_IAK_PERSISTENT, 0x8102_0001);
    }
}
