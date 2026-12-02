//! `TPM_HT_*` handle-type prefixes (top byte of a 32-bit handle).

// --- TPM_HT (handle types, as the top byte of a handle) ---
pub const TPM_HT_PCR: u8 = 0x00;
pub const TPM_HT_NV_INDEX: u8 = 0x01;
pub const TPM_HT_HMAC_SESSION: u8 = 0x02;
pub const TPM_HT_POLICY_SESSION: u8 = 0x03;
pub const TPM_HT_PERMANENT: u8 = 0x40;
pub const TPM_HT_TRANSIENT: u8 = 0x80;
pub const TPM_HT_PERSISTENT: u8 = 0x81;
/// `TPM_HT_LOADED_SESSION` as a GetCapability property (`type << 24`).
pub const TPM_HT_LOADED_SESSION: u32 = 0x0200_0000;
