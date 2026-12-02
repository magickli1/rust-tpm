//! `TPM_ECC_*` curve identifiers (TPM 2.0 Library Part 2 `TPM_ECC_CURVE`).

// --- TPM_ECC_CURVE ---
pub const TPM_ECC_NONE: u16 = 0x0000;
pub const TPM_ECC_NIST_P192: u16 = 0x0001;
pub const TPM_ECC_NIST_P224: u16 = 0x0002;
pub const TPM_ECC_NIST_P256: u16 = 0x0003;
pub const TPM_ECC_NIST_P384: u16 = 0x0004;
pub const TPM_ECC_NIST_P521: u16 = 0x0005;
pub const TPM_ECC_BN_P256: u16 = 0x0010;
pub const TPM_ECC_BN_P638: u16 = 0x0011;
pub const TPM_ECC_SM2_P256: u16 = 0x0020;
