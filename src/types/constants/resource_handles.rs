//! `TPM_RH_*` / `TPM_RS_*` permanent handle and session-handle values.

// --- TPM_RH / TPM_RS (permanent handles) ---
pub const TPM_RH_OWNER: u32 = 0x4000_0001;
pub const TPM_RH_NULL: u32 = 0x4000_0007;
pub const TPM_RH_UNASSIGNED: u32 = 0x4000_0008;
pub const TPM_RS_PW: u32 = 0x4000_0009;
pub const TPM_RH_LOCKOUT: u32 = 0x4000_000A;
pub const TPM_RH_ENDORSEMENT: u32 = 0x4000_000B;
pub const TPM_RH_PLATFORM: u32 = 0x4000_000C;
pub const TPM_RH_PLATFORM_NV: u32 = 0x4000_000D;
