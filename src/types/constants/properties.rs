//! `TPM_PT_*` TPM property identifiers (TPM 2.0 Library Part 2 `TPM_PT`).

// --- TPM_PT ---
pub const TPM_PT_FAMILY_INDICATOR: u32 = 0x0000_0100;
/// Conventional TPM 2.0 family indicator value (`"2.0"` as four bytes).
pub const TPM_PT_FAMILY_INDICATOR_VALUE: u32 = 0x322E_3000;
/// Size of the largest digest (GetRandom bound).
pub const TPM_PT_MAX_DIGEST: u32 = 0x0000_010C;
/// Size of the TPM input buffer.
pub const TPM_PT_INPUT_BUFFER: u32 = 0x0000_010D;
pub const TPM_PT_NV_BUFFER_MAX: u32 = 0x0000_012C;
pub const TPM_PT_PERMANENT: u32 = 0x0000_0200;
pub const TPM_PT_STARTUP_CLEAR: u32 = 0x0000_0201;
