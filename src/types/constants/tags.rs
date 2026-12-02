//! `TPM_ST_*` structure tags and related constants (TPM 2.0 Library Part 2 `TPM_ST`).

// --- TPM_ST (structure tags) ---
pub const TPM_ST_RSP_COMMAND: u16 = 0x00C4;
pub const TPM_ST_NULL: u16 = 0x8000;
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM_ST_SESSIONS: u16 = 0x8002;
pub const TPM_ST_ATTEST_NV: u16 = 0x8014;
pub const TPM_ST_ATTEST_COMMAND_AUDIT: u16 = 0x8015;
pub const TPM_ST_ATTEST_SESSION_AUDIT: u16 = 0x8016;
pub const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
pub const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
pub const TPM_ST_ATTEST_TIME: u16 = 0x8019;
pub const TPM_ST_ATTEST_CREATION: u16 = 0x801A;
pub const TPM_ST_ATTEST_NV_DIGEST: u16 = 0x801C;
pub const TPM_ST_CREATION: u16 = 0x8021;
/// Tag for `TPMT_TK_VERIFIED` (PolicyAuthorize checkTicket).
pub const TPM_ST_VERIFIED: u16 = 0x8022;
pub const TPM_ST_AUTH_SECRET: u16 = 0x8023;
pub const TPM_ST_HASHCHECK: u16 = 0x8024;
pub const TPM_ST_AUTH_SIGNED: u16 = 0x8025;

/// `TPM_GENERATED_VALUE` (`TPMS_ATTEST.magic`).
pub const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
